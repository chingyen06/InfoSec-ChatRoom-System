from __future__ import annotations

import base64
import json
import os
import secrets
import uuid

from copy import deepcopy
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from urllib.parse import urlencode

import pytest

from client.crypto.key_manager import (
    generate_ed25519_keypair,
    generate_x25519_keypair,
    serialize_public_key,
)

from client.protocol import (
    SessionIdentity,
    SessionRole,
    SessionState,
    SessionRegistry,
    SecureSession,

    InitiatorHandshake,
    respond_to_handshake,

    establish_session_keys,
    KeyConfirmationController,

    build_key_exchange_send_frame,
    parse_key_exchange_receive_frame,

    build_secure_send_frame,
    decrypt_secure_receive_frame,

    ReplayRejectedError,
    ProtocolError,
)

from client.protocol.canonical import (
    strict_json_loads,
    parse_receive_frame_json,
)


pytestmark = pytest.mark.skipif(
    os.getenv("RUN_BACKEND_INTEGRATION") != "1",

    reason="Backend integration tests are opt-in",
)


HTTP_BASE_URL = os.getenv(
    "TEST_BACKEND_HTTP_URL",
    "http://server:8000",
)

WS_BASE_URL = os.getenv(
    "TEST_BACKEND_WS_URL",
    "ws://server:8000",
)

TIMEOUT = 10

def http_request(
    method,
    path,
    *,
    body=None,
    token=None,
):

    headers = {
        "Accept": "application/json",
    }

    if token is not None:

        headers["Authorization"] = (
            f"Bearer {token}"
        )

    data = None

    if body is not None:

        headers["Content-Type"] = (
            "application/json"
        )

        data = json.dumps(body).encode("utf-8")

    request = Request(
        f"{HTTP_BASE_URL}{path}",

        data=data,
        headers=headers,
        method=method,
    )

    try:

        with urlopen(
            request,
            timeout=TIMEOUT,
        ) as response:

            return json.loads(
                response.read()
            )

    except HTTPError as error:

        pytest.fail(
            f"{method} {path}: HTTP {error.code}"
        )

def encode_public_key(public_key):

    return base64.b64encode(
        serialize_public_key(public_key)
    ).decode("ascii")

def create_account(prefix):

    username = (
        f"crypto_{prefix}_{uuid.uuid4().hex[:12]}"
    )

    password = secrets.token_urlsafe(24)

    user = http_request(
        "POST",
        "/register",

        body={
            "username": username,
            "password": password,
        },
    )

    login = http_request(
        "POST",
        "/login",

        body={
            "username": username,
            "password": password,
        },
    )

    token = login["access_token"]

    signing_private, signing_public = (
        generate_ed25519_keypair()
    )

    exchange_private, exchange_public = (
        generate_x25519_keypair()
    )

    device = http_request(
        "POST",
        "/devices",

        token=token,

        body={
            "name": f"{prefix}-crypto-test",

            "ed25519_public_key": (
                encode_public_key(signing_public)
            ),

            "x25519_public_key": (
                encode_public_key(exchange_public)
            ),
        },
    )

    assert device["user_id"] == user["id"]

    return {
        "user_id": user["id"],
        "device_id": device["id"],

        "username": username,
        "token": token,

        "signing_private": signing_private,
        "signing_public": signing_public,

        "exchange_private": exchange_private,
        "exchange_public": exchange_public,
    }

@pytest.fixture(scope="module")
def accounts():

    return {
        "alice": create_account("alice"),
        "bob": create_account("bob"),
    }

def open_websocket(account):

    from websockets.sync.client import connect

    query = urlencode({
        "token": account["token"],
        "device_id": account["device_id"],
    })

    return connect(
        f"{WS_BASE_URL}/ws?{query}",

        open_timeout=TIMEOUT,
        close_timeout=5,
        max_size=131072,
    )


def send_frame(websocket, frame):

    websocket.send(
        json.dumps(frame)
    )


def receive_frame(websocket, expected_type):

    raw = websocket.recv(
        timeout=TIMEOUT
    )

    frame = strict_json_loads(raw)

    assert frame["v"] == 1

    assert frame["type"] == expected_type, (
        f"Expected {expected_type}, "
        f"received {frame.get('type')}, "
        f"error code={frame.get('code')}"
    )

    return frame


def receive_error(websocket, expected_code):

    frame = receive_frame(
        websocket,
        "error",
    )

    assert frame["code"] == expected_code

    return frame

@pytest.fixture
def connections(accounts):

    with open_websocket(
        accounts["alice"]
    ) as alice_ws:

        with open_websocket(
            accounts["bob"]
        ) as bob_ws:

            yield {
                "alice": alice_ws,
                "bob": bob_ws,
            }

def create_sessions(accounts):

    alice_account = accounts["alice"]
    bob_account = accounts["bob"]

    alice_identity = (
        SessionIdentity.create_initiator(

            local_user_id=(
                alice_account["user_id"]
            ),

            local_device_id=(
                alice_account["device_id"]
            ),

            peer_user_id=(
                bob_account["user_id"]
            ),

            peer_device_id=(
                bob_account["device_id"]
            ),
        )
    )

    bob_identity = SessionIdentity(

        session_id=alice_identity.session_id,

        local_user_id=alice_identity.peer_user_id,
        local_device_id=alice_identity.peer_device_id,

        peer_user_id=alice_identity.local_user_id,
        peer_device_id=alice_identity.local_device_id,

        role=SessionRole.RESPONDER,
    )

    alice = SecureSession(alice_identity)

    bob = SecureSession(bob_identity)

    alice_registry = SessionRegistry(
        local_user_id=alice_identity.local_user_id,
        local_device_id=alice_identity.local_device_id,
    )

    bob_registry = SessionRegistry(
        local_user_id=bob_identity.local_user_id,
        local_device_id=bob_identity.local_device_id,
    )

    return {
        "alice": alice,
        "bob": bob,

        "alice_registry": alice_registry,
        "bob_registry": bob_registry,
    }

def relay_key_exchange(
    payload,
    sender_session,
    receiver_session,
    sender_ws,
    receiver_ws,
):

    outgoing = build_key_exchange_send_frame(

        sender_session.identity,

        payload,
    )

    send_frame(
        sender_ws,
        outgoing,
    )

    incoming = receive_frame(
        receiver_ws,

        "key_exchange",
    )

    ack = receive_frame(
        sender_ws,

        "key_exchange_ack",
    )

    assert (
        ack["data"]["session_id"]
        == sender_session.session_id
    )

    assert (
        ack["data"]["payload_type"]
        == payload.type
    )

    restored = parse_key_exchange_receive_frame(

        json.dumps(incoming),

        receiver_session.identity,
    )

    assert restored == payload

    return restored

def establish_real_sessions(
    accounts,
    connections,
):

    sessions = create_sessions(accounts)

    alice = sessions["alice"]
    bob = sessions["bob"]

    alice_account = accounts["alice"]
    bob_account = accounts["bob"]

    alice_ws = connections["alice"]
    bob_ws = connections["bob"]

    initiator = InitiatorHandshake(

        alice,

        sessions["alice_registry"],

        alice_account["signing_private"],

        bob_account["signing_public"],
    )

    # Step 1 — Init

    initiation = relay_key_exchange(

        initiator.start(),

        alice,
        bob,

        alice_ws,
        bob_ws,
    )

    # Step 2 — Response

    response, bob_result = respond_to_handshake(

        initiation,

        bob,

        sessions["bob_registry"],

        bob_account["signing_private"],

        alice_account["signing_public"],
    )

    received_response = relay_key_exchange(

        response,

        bob,
        alice,

        bob_ws,
        alice_ws,
    )

    alice_result = initiator.finish(
        received_response
    )

    # Step 3 — HKDF

    alice_keys = establish_session_keys(
        alice,
        alice_result,
    )

    bob_keys = establish_session_keys(
        bob,
        bob_result,
    )

    assert (
        alice_keys.send_key
        == bob_keys.receive_key
    )

    assert (
        bob_keys.send_key
        == alice_keys.receive_key
    )

    # Step 4 — Key Confirmation

    alice_controller = KeyConfirmationController(
        alice,
        alice_keys,
    )

    bob_controller = KeyConfirmationController(
        bob,
        bob_keys,
    )

    initiator_proof = relay_key_exchange(

        alice_controller.start(),

        alice,
        bob,

        alice_ws,
        bob_ws,
    )

    responder_proof = relay_key_exchange(

        bob_controller.respond(
            initiator_proof
        ),

        bob,
        alice,

        bob_ws,
        alice_ws,
    )

    alice_controller.finish(
        responder_proof
    )

    assert alice.state == SessionState.ACTIVE

    assert bob.state == SessionState.ACTIVE

    return sessions

@pytest.fixture
def active_sessions(
    accounts,
    connections,
):

    sessions = establish_real_sessions(
        accounts,
        connections,
    )

    try:

        yield sessions

    finally:

        sessions["alice"].close()
        sessions["bob"].close()

def test_backend_health():

    assert http_request(
        "GET",
        "/health",
    ) is not None

    assert http_request(
        "GET",
        "/health/db",
    ) is not None

def test_registered_device_public_keys(accounts):

    for account in accounts.values():

        device = http_request(

            "GET",

            f"/devices/{account['device_id']}",

            token=account["token"],
        )

        assert device["id"] == (
            account["device_id"]
        )

        assert device["user_id"] == (
            account["user_id"]
        )

        assert device["ed25519_public_key"] == (
            encode_public_key(
                account["signing_public"]
            )
        )

        assert device["x25519_public_key"] == (
            encode_public_key(
                account["exchange_public"]
            )
        )

def test_real_authenticated_handshake(
    active_sessions,
):

    alice = active_sessions["alice"]

    bob = active_sessions["bob"]

    assert alice.session_id == bob.session_id

    assert alice.state == SessionState.ACTIVE

    assert bob.state == SessionState.ACTIVE

    assert alice.sent_count == 0

    assert bob.sent_count == 0

    assert alice.highest_received_sequence == 0

    assert bob.highest_received_sequence == 0

def transfer_secure_message(
    sender_session,
    receiver_session,

    sender_account,

    sender_ws,
    receiver_ws,

    plaintext,
):

    outgoing = build_secure_send_frame(

        session=sender_session,

        signing_private_key=(
            sender_account["signing_private"]
        ),

        plaintext=plaintext,
    )

    send_frame(
        sender_ws,
        outgoing,
    )

    incoming = receive_frame(
        receiver_ws,
        "message",
    )

    sender_echo = receive_frame(
        sender_ws,
        "message",
    )

    assert incoming == sender_echo

    received_data = incoming["data"]

    assert received_data["session_id"] == (
        sender_session.session_id
    )

    assert received_data["sender_id"] == (
        sender_session.identity.local_user_id
    )

    assert received_data["sender_device_id"] == (
        sender_session.identity.local_device_id
    )

    for field, value in outgoing["data"].items():

        assert received_data[field] == value

    recovered = decrypt_secure_receive_frame(

        session=receiver_session,

        trusted_signing_public_key=(
            sender_account["signing_public"]
        ),

        raw_frame=json.dumps(incoming),
    )

    assert recovered == plaintext

    return outgoing, incoming

def test_real_secure_message_delivery(
    accounts,
    connections,
    active_sessions,
):

    _, incoming = transfer_secure_message(

        active_sessions["alice"],
        active_sessions["bob"],

        accounts["alice"],

        connections["alice"],
        connections["bob"],

        b"Hello from real encrypted transport",
    )

    assert incoming["data"]["sequence"] == 1

    assert (
        active_sessions["bob"]
        .highest_received_sequence == 1
    )

def test_real_bidirectional_messaging(
    accounts,
    connections,
    active_sessions,
):

    alice = active_sessions["alice"]
    bob = active_sessions["bob"]

    _, first = transfer_secure_message(

        alice,
        bob,

        accounts["alice"],

        connections["alice"],
        connections["bob"],

        "Alice 傳送加密訊息".encode("utf-8"),
    )

    _, second = transfer_secure_message(

        bob,
        alice,

        accounts["bob"],

        connections["bob"],
        connections["alice"],

        "Bob 回覆加密訊息".encode("utf-8"),
    )

    assert first["data"]["sequence"] == 1

    assert second["data"]["sequence"] == 1

    assert alice.sent_count == 1

    assert bob.sent_count == 1

    assert alice.highest_received_sequence == 1

    assert bob.highest_received_sequence == 1

def get_session_history(
    account,
    peer,
    session_id,
):

    query = urlencode({
        "peer_id": peer["user_id"],
        "device_id": account["device_id"],
        "session_id": session_id,
        "type": "message",
    })

    return http_request(

        "GET",

        f"/messages?{query}",

        token=account["token"],
    )

def test_backend_idempotent_retry(
    accounts,
    connections,
    active_sessions,
):

    outgoing, incoming = transfer_secure_message(

        active_sessions["alice"],
        active_sessions["bob"],

        accounts["alice"],

        connections["alice"],
        connections["bob"],

        b"Idempotent retry",
    )

    # Retry the exact original envelope.

    send_frame(
        connections["alice"],
        outgoing,
    )

    retry_result = receive_frame(
        connections["alice"],
        "message",
    )

    assert retry_result == incoming

    # Backend must not forward a duplicate.

    with pytest.raises(TimeoutError):

        connections["bob"].recv(
            timeout=0.5
        )

    history = get_session_history(

        accounts["alice"],

        accounts["bob"],

        active_sessions["alice"].session_id,
    )

    assert len(history) == 1

    assert history[0]["id"] == (
        incoming["data"]["id"]
    )

    assert active_sessions["alice"].sent_count == 1

def test_client_replay_of_real_backend_message(
    accounts,
    connections,
    active_sessions,
):

    _, incoming = transfer_secure_message(

        active_sessions["alice"],
        active_sessions["bob"],

        accounts["alice"],

        connections["alice"],
        connections["bob"],

        b"Replay protected message",
    )

    replayed = deepcopy(incoming)

    replayed["data"]["id"] = str(
        uuid.uuid4()
    )

    with pytest.raises(ReplayRejectedError):

        decrypt_secure_receive_frame(

            session=active_sessions["bob"],

            trusted_signing_public_key=(
                accounts["alice"]["signing_public"]
            ),

            raw_frame=json.dumps(replayed),
        )

    assert (
        active_sessions["bob"]
        .highest_received_sequence == 1
    )

def test_backend_sequence_conflict(
    accounts,
    connections,
    active_sessions,
):

    outgoing, incoming = transfer_secure_message(

        active_sessions["alice"],
        active_sessions["bob"],

        accounts["alice"],

        connections["alice"],
        connections["bob"],

        b"Original encrypted message",
    )

    modified = deepcopy(outgoing)

    raw = base64.b64decode(
        modified["data"]["ciphertext"]
    )

    modified_ciphertext = (
        bytes([raw[0] ^ 1])
        + raw[1:]
    )

    modified["data"]["ciphertext"] = (
        base64.b64encode(
            modified_ciphertext
        ).decode("ascii")
    )

    # Session ID and Sequence remain unchanged.

    send_frame(
        connections["alice"],
        modified,
    )

    receive_error(
        connections["alice"],
        "duplicate_sequence",
    )

    history = get_session_history(

        accounts["alice"],

        accounts["bob"],

        active_sessions["alice"].session_id,
    )

    assert len(history) == 1

    assert history[0]["ciphertext"] == (
        incoming["data"]["ciphertext"]
    )

def test_new_session_resets_sequence(
    accounts,
    connections,
    active_sessions,
):

    first_sessions = active_sessions

    _, first = transfer_secure_message(

        first_sessions["alice"],
        first_sessions["bob"],

        accounts["alice"],

        connections["alice"],
        connections["bob"],

        b"First session message",
    )

    first_sessions["alice"].close()

    first_sessions["bob"].close()

    second_sessions = establish_real_sessions(
        accounts,
        connections,
    )

    try:

        assert (
            first_sessions["alice"].session_id
            != second_sessions["alice"].session_id
        )

        _, second = transfer_secure_message(

            second_sessions["alice"],
            second_sessions["bob"],

            accounts["alice"],

            connections["alice"],
            connections["bob"],

            b"Second session message",
        )

        assert first["data"]["sequence"] == 1

        assert second["data"]["sequence"] == 1

        assert first["data"]["id"] != (
            second["data"]["id"]
        )

        assert first["data"]["session_id"] != (
            second["data"]["session_id"]
        )

        first_history = get_session_history(

            accounts["alice"],
            accounts["bob"],

            first_sessions["alice"].session_id,
        )

        second_history = get_session_history(

            accounts["alice"],
            accounts["bob"],

            second_sessions["alice"].session_id,
        )

        assert len(first_history) == 1

        assert len(second_history) == 1

    finally:

        second_sessions["alice"].close()
        second_sessions["bob"].close()

def test_encrypted_history_compatibility(
    accounts,
    connections,
    active_sessions,
):

    alice = active_sessions["alice"]
    bob = active_sessions["bob"]

    outgoing, incoming = transfer_secure_message(

        alice,
        bob,

        accounts["alice"],

        connections["alice"],
        connections["bob"],

        b"Encrypted history verification",
    )

    history = get_session_history(

        accounts["bob"],

        accounts["alice"],

        bob.session_id,
    )

    assert len(history) == 1

    stored = history[0]

    assert stored["type"] == "message"

    assert stored["version"] == 2

    assert stored["id"] == incoming["data"]["id"]

    for field, value in outgoing["data"].items():

        assert stored[field] == value

    assert "plaintext" not in stored

    assert "session_key" not in stored

    assert "private_key" not in stored

    # History envelope must remain compatible
    # with the cryptographic parser.

    history_frame = {
        "v": 1,
        "type": "message",
        "data": stored,
    }

    envelope = parse_receive_frame_json(
        json.dumps(history_frame)
    )

    assert envelope.header.session_id == (
        bob.session_id
    )

    assert envelope.header.sequence == 1

def test_handshake_not_stored_as_message(
    accounts,
    active_sessions,
):

    history = get_session_history(

        accounts["alice"],

        accounts["bob"],

        active_sessions["alice"].session_id,
    )

    assert history == []

def test_backend_rejects_plaintext_downgrade(
    accounts,
    connections,
):

    legacy_frame = {
        "v": 1,

        "type": "message",

        "data": {
            "version": 1,

            "recipient_id": (
                accounts["bob"]["user_id"]
            ),

            "ciphertext": "test-only plaintext",
        },
    }

    send_frame(
        connections["alice"],
        legacy_frame,
    )

    receive_error(
        connections["alice"],
        "downgrade_rejected",
    )

def test_client_rejects_downgraded_backend_frame(
    accounts,
    connections,
    active_sessions,
):

    _, incoming = transfer_secure_message(

        active_sessions["alice"],
        active_sessions["bob"],

        accounts["alice"],

        connections["alice"],
        connections["bob"],

        b"Version downgrade test",
    )

    modified = deepcopy(incoming)

    modified["data"]["version"] = 1

    with pytest.raises(ProtocolError):

        decrypt_secure_receive_frame(

            session=active_sessions["bob"],

            trusted_signing_public_key=(
                accounts["alice"]["signing_public"]
            ),

            raw_frame=json.dumps(modified),
        )

