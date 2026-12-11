import json
import uuid

from dataclasses import replace

import pytest

from client.crypto.key_manager import (
    generate_ed25519_keypair,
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

    KeyExchangeFrameValidationError,
    KeyExchangeFrameIdentityError,
)

import base64

from copy import deepcopy

from client.protocol import (
    HandshakeMessage,
    ConfirmationMessage,

    HandshakeValidationError,
    HandshakeAuthenticationError,
    HandshakeIdentityError,
    HandshakeStateError,

    ConfirmationValidationError,
    ConfirmationAuthenticationError,
    ConfirmationStateError,

    DuplicateJSONKeyError,
    ProtocolError,
    DuplicateSessionError,

    encrypt_secure_message,
    decrypt_secure_message,

    build_secure_send_frame,
    decrypt_secure_receive_frame,

    ReplayRejectedError,
)


@pytest.fixture
def context():

    alice_private, alice_public = (
        generate_ed25519_keypair()
    )

    bob_private, bob_public = (
        generate_ed25519_keypair()
    )

    alice_identity = (
        SessionIdentity.create_initiator(
            local_user_id=str(uuid.uuid4()),
            local_device_id=str(uuid.uuid4()),
            peer_user_id=str(uuid.uuid4()),
            peer_device_id=str(uuid.uuid4()),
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

    initiator = InitiatorHandshake(
        alice,
        alice_registry,
        alice_private,
        bob_public,
    )

    return {
        "alice": alice,
        "bob": bob,

        "alice_private": alice_private,
        "alice_public": alice_public,

        "bob_private": bob_private,
        "bob_public": bob_public,

        "bob_registry": bob_registry,
        "initiator": initiator,
    }


def simulate_backend_relay(
    frame,
    sender_identity,
):

    return {
        "v": frame["v"],
        "type": frame["type"],

        "data": {
            **frame["data"],

            "sender_id": (
                sender_identity.local_user_id
            ),

            "sender_device_id": (
                sender_identity.local_device_id
            ),
        },
    }

def test_init_send_frame_structure(context):

    identity = context["alice"].identity

    initiation = context["initiator"].start()

    frame = build_key_exchange_send_frame(
        identity,
        initiation,
    )

    assert set(frame) == {
        "v",
        "type",
        "data",
    }

    assert frame["v"] == 1

    assert frame["type"] == "key_exchange"

    assert set(frame["data"]) == {
        "recipient_id",
        "recipient_device_id",
        "payload",
    }

    assert (
        frame["data"]["recipient_id"]
        == identity.peer_user_id
    )

    assert (
        frame["data"]["recipient_device_id"]
        == identity.peer_device_id
    )

    assert (
        frame["data"]["payload"]
        == initiation.to_dict()
    )

def test_init_frame_round_trip(context):

    initiation = context["initiator"].start()

    outgoing = build_key_exchange_send_frame(
        context["alice"].identity,
        initiation,
    )

    incoming = simulate_backend_relay(
        outgoing,
        context["alice"].identity,
    )

    restored = parse_key_exchange_receive_frame(
        json.dumps(incoming),
        context["bob"].identity,
    )

    assert restored == initiation

def test_complete_handshake_through_frames(context):

    alice = context["alice"]

    bob = context["bob"]

    initiator = context["initiator"]

    def transfer(payload, sender, receiver):

        outgoing = build_key_exchange_send_frame(
            sender.identity,
            payload,
        )

        incoming = simulate_backend_relay(
            outgoing,
            sender.identity,
        )

        return parse_key_exchange_receive_frame(
            json.dumps(incoming),
            receiver.identity,
        )

    # 1. Initiator -> Responder

    initiation = transfer(
        initiator.start(),
        alice,
        bob,
    )

    # 2. Responder -> Initiator

    response, bob_result = respond_to_handshake(
        initiation,

        bob,

        context["bob_registry"],

        context["bob_private"],

        context["alice_public"],
    )

    received_response = transfer(
        response,
        bob,
        alice,
    )

    alice_result = initiator.finish(
        received_response
    )

    # 3. Directional key establishment

    alice_keys = establish_session_keys(
        alice,
        alice_result,
    )

    bob_keys = establish_session_keys(
        bob,
        bob_result,
    )

    alice_controller = KeyConfirmationController(
        alice,
        alice_keys,
    )

    bob_controller = KeyConfirmationController(
        bob,
        bob_keys,
    )

    # 4. Initiator confirmation

    init_proof = transfer(
        alice_controller.start(),
        alice,
        bob,
    )

    # 5. Responder confirmation

    response_proof = transfer(
        bob_controller.respond(init_proof),
        bob,
        alice,
    )

    alice_controller.finish(response_proof)

    assert alice.state == SessionState.ACTIVE

    assert bob.state == SessionState.ACTIVE

    assert alice_keys.send_key == bob_keys.receive_key

    assert bob_keys.send_key == alice_keys.receive_key

@pytest.mark.parametrize(
    "field",
    [
        "sender_id",
        "sender_device_id",
        "recipient_id",
        "recipient_device_id",
    ],
)
def test_modified_route_rejected(context, field):

    initiation = context["initiator"].start()

    outgoing = build_key_exchange_send_frame(
        context["alice"].identity,
        initiation,
    )

    incoming = simulate_backend_relay(
        outgoing,
        context["alice"].identity,
    )

    incoming["data"][field] = str(uuid.uuid4())

    with pytest.raises(
        KeyExchangeFrameIdentityError
    ):

        parse_key_exchange_receive_frame(
            json.dumps(incoming),
            context["bob"].identity,
        )


@pytest.mark.parametrize(
    "version",
    [0, 2, True, "1"],
)
def test_invalid_frame_version(context, version):

    initiation = context["initiator"].start()

    outgoing = build_key_exchange_send_frame(
        context["alice"].identity,
        initiation,
    )

    incoming = simulate_backend_relay(
        outgoing,
        context["alice"].identity,
    )

    incoming["v"] = version

    with pytest.raises(
        KeyExchangeFrameValidationError
    ):

        parse_key_exchange_receive_frame(
            json.dumps(incoming),
            context["bob"].identity,
        )


def test_wrong_outgoing_direction(context):

    initiation = context["initiator"].start()

    with pytest.raises(
        KeyExchangeFrameIdentityError
    ):

        build_key_exchange_send_frame(
            context["bob"].identity,
            initiation,
        )


def test_wrong_session_id(context):

    initiation = context["initiator"].start()

    modified = replace(
        initiation,
        session_id=str(uuid.uuid4()),
    )

    with pytest.raises(
        KeyExchangeFrameIdentityError
    ):

        build_key_exchange_send_frame(
            context["alice"].identity,
            modified,
        )


def test_ack_cannot_be_used_as_confirmation(context):

    ack = {
        "v": 1,
        "type": "key_exchange_ack",

        "data": {
            "session_id": (
                context["alice"].session_id
            ),

            "payload_type": "confirmation",
        },
    }

    with pytest.raises(
        KeyExchangeFrameValidationError
    ):

        parse_key_exchange_receive_frame(
            json.dumps(ack),
            context["alice"].identity,
        )

    assert (
        context["alice"].state
        == SessionState.PENDING
    )

# ==========================================
# Phase 2-3-4-4
# Cryptographic Protocol Frame Security
# ==========================================

def make_init_receive_frame(context):

    initiation = context["initiator"].start()

    outgoing = build_key_exchange_send_frame(
        context["alice"].identity,
        initiation,
    )

    incoming = simulate_backend_relay(
        outgoing,
        context["alice"].identity,
    )

    return initiation, incoming


def transfer_payload(payload, sender, receiver):

    outgoing = build_key_exchange_send_frame(
        sender.identity,
        payload,
    )

    incoming = simulate_backend_relay(
        outgoing,
        sender.identity,
    )

    return parse_key_exchange_receive_frame(
        json.dumps(incoming),
        receiver.identity,
    )


def flip_encoded_byte(value: str) -> str:

    raw = base64.b64decode(
        value,
        validate=True,
    )

    modified = (
        bytes([raw[0] ^ 1])
        + raw[1:]
    )

    return base64.b64encode(
        modified
    ).decode("ascii")


def establish_confirmation_controllers(context):

    alice = context["alice"]
    bob = context["bob"]

    initiator = context["initiator"]

    initiation = transfer_payload(
        initiator.start(),
        alice,
        bob,
    )

    response, bob_result = respond_to_handshake(
        initiation,

        bob,
        context["bob_registry"],

        context["bob_private"],
        context["alice_public"],
    )

    received_response = transfer_payload(
        response,
        bob,
        alice,
    )

    alice_result = initiator.finish(
        received_response
    )

    alice_keys = establish_session_keys(
        alice,
        alice_result,
    )

    bob_keys = establish_session_keys(
        bob,
        bob_result,
    )

    return (
        KeyConfirmationController(
            alice,
            alice_keys,
        ),

        KeyConfirmationController(
            bob,
            bob_keys,
        ),
    )

@pytest.mark.parametrize(
    "field",
    ["v", "type", "data"],
)
def test_frame_missing_field(context, field):

    _, incoming = make_init_receive_frame(
        context
    )

    del incoming[field]

    with pytest.raises(
        KeyExchangeFrameValidationError
    ):

        parse_key_exchange_receive_frame(
            json.dumps(incoming),
            context["bob"].identity,
        )

def test_frame_unexpected_field(context):

    _, incoming = make_init_receive_frame(
        context
    )

    incoming["unexpected"] = True

    with pytest.raises(
        KeyExchangeFrameValidationError
    ):

        parse_key_exchange_receive_frame(
            json.dumps(incoming),
            context["bob"].identity,
        )

@pytest.mark.parametrize(
    "data",
    [None, [], "invalid", 123],
)
def test_invalid_frame_data(context, data):

    _, incoming = make_init_receive_frame(
        context
    )

    incoming["data"] = data

    with pytest.raises(
        KeyExchangeFrameValidationError
    ):

        parse_key_exchange_receive_frame(
            json.dumps(incoming),
            context["bob"].identity,
        )

@pytest.mark.parametrize(
    "data",
    [None, [], "invalid", 123],
)
def test_invalid_frame_data(context, data):

    _, incoming = make_init_receive_frame(
        context
    )

    incoming["data"] = data

    with pytest.raises(
        KeyExchangeFrameValidationError
    ):

        parse_key_exchange_receive_frame(
            json.dumps(incoming),
            context["bob"].identity,
        )

@pytest.mark.parametrize(
    "field",
    [
        "sender_id",
        "sender_device_id",
        "recipient_id",
        "recipient_device_id",
        "payload",
    ],
)
def test_missing_receive_data_field(
    context,
    field,
):

    _, incoming = make_init_receive_frame(
        context
    )

    del incoming["data"][field]

    with pytest.raises(
        KeyExchangeFrameValidationError
    ):

        parse_key_exchange_receive_frame(
            json.dumps(incoming),
            context["bob"].identity,
        )


def test_unexpected_receive_data_field(context):

    _, incoming = make_init_receive_frame(
        context
    )

    incoming["data"]["session_key"] = "invalid"

    with pytest.raises(
        KeyExchangeFrameValidationError
    ):

        parse_key_exchange_receive_frame(
            json.dumps(incoming),
            context["bob"].identity,
        )

@pytest.mark.parametrize(
    "field",
    [
        "v",
        "sender_id",
        "session_id",
        "signature",
    ],
)
def test_duplicate_json_fields_rejected(
    context,
    field,
):

    _, incoming = make_init_receive_frame(
        context
    )

    raw = json.dumps(incoming)

    token = f'"{field}":'

    assert token in raw

    modified = raw.replace(
        token,
        f'{token} null, {token}',
        1,
    )

    with pytest.raises(DuplicateJSONKeyError):

        parse_key_exchange_receive_frame(
            modified,
            context["bob"].identity,
        )

    assert context["bob"].state == (
        SessionState.PENDING
    )

@pytest.mark.parametrize(
    "payload",
    [None, [], "invalid", 123],
)
def test_invalid_payload_object(
    context,
    payload,
):

    _, incoming = make_init_receive_frame(
        context
    )

    incoming["data"]["payload"] = payload

    with pytest.raises(
        KeyExchangeFrameValidationError
    ):

        parse_key_exchange_receive_frame(
            json.dumps(incoming),
            context["bob"].identity,
        )

@pytest.mark.parametrize(
    "payload_type",
    [
        "message",
        "ack",
        "unknown",
        None,
    ],
)
def test_unsupported_payload_type(
    context,
    payload_type,
):

    _, incoming = make_init_receive_frame(
        context
    )

    incoming["data"]["payload"]["type"] = (
        payload_type
    )

    with pytest.raises(
        KeyExchangeFrameValidationError
    ):

        parse_key_exchange_receive_frame(
            json.dumps(incoming),
            context["bob"].identity,
        )

@pytest.mark.parametrize(
    "version",
    [0, 1, 3, True, "2"],
)
def test_handshake_payload_downgrade(
    context,
    version,
):

    _, incoming = make_init_receive_frame(
        context
    )

    incoming["data"]["payload"]["version"] = (
        version
    )

    with pytest.raises(
        HandshakeValidationError
    ):

        parse_key_exchange_receive_frame(
            json.dumps(incoming),
            context["bob"].identity,
        )

@pytest.mark.parametrize(
    "version",
    [0, 1, 3, True, "2"],
)
def test_confirmation_payload_downgrade(
    context,
    version,
):

    alice_controller, _ = (
        establish_confirmation_controllers(
            context
        )
    )

    proof = alice_controller.start()

    outgoing = build_key_exchange_send_frame(
        context["alice"].identity,
        proof,
    )

    incoming = simulate_backend_relay(
        outgoing,
        context["alice"].identity,
    )

    incoming["data"]["payload"]["version"] = (
        version
    )

    with pytest.raises(
        ConfirmationValidationError
    ):

        parse_key_exchange_receive_frame(
            json.dumps(incoming),
            context["bob"].identity,
        )

@pytest.mark.parametrize(
    "field",
    [
        "initiator_user_id",
        "initiator_device_id",
        "responder_user_id",
        "responder_device_id",
    ],
)
def test_inner_handshake_identity_tampering(
    context,
    field,
):

    _, incoming = make_init_receive_frame(
        context
    )

    incoming["data"]["payload"][field] = (
        str(uuid.uuid4())
    )

    with pytest.raises(
        HandshakeIdentityError
    ):

        parse_key_exchange_receive_frame(
            json.dumps(incoming),
            context["bob"].identity,
        )

def test_cross_session_init_frame_injection(
    context,
):

    _, incoming = make_init_receive_frame(
        context
    )

    another_identity = replace(
        context["bob"].identity,

        session_id=str(uuid.uuid4()),
    )

    with pytest.raises(
        KeyExchangeFrameIdentityError
    ):

        parse_key_exchange_receive_frame(
            json.dumps(incoming),
            another_identity,
        )

def test_cross_session_confirmation_injection(
    context,
):

    alice_controller, _ = (
        establish_confirmation_controllers(
            context
        )
    )

    proof = alice_controller.start()

    outgoing = build_key_exchange_send_frame(
        context["alice"].identity,
        proof,
    )

    incoming = simulate_backend_relay(
        outgoing,
        context["alice"].identity,
    )

    another_identity = replace(
        context["bob"].identity,

        session_id=str(uuid.uuid4()),
    )

    with pytest.raises(
        KeyExchangeFrameIdentityError
    ):

        parse_key_exchange_receive_frame(
            json.dumps(incoming),
            another_identity,
        )

@pytest.mark.parametrize(
    "field",
    [
        "signature",
        "ephemeral_public_key",
    ],
)
def test_init_cryptographic_payload_tampering(
    context,
    field,
):

    _, incoming = make_init_receive_frame(
        context
    )

    payload = incoming["data"]["payload"]

    payload[field] = flip_encoded_byte(
        payload[field]
    )

    # Structural validation succeeds.

    restored = parse_key_exchange_receive_frame(
        json.dumps(incoming),
        context["bob"].identity,
    )

    assert type(restored) is HandshakeMessage

    # Cryptographic authentication must fail.

    with pytest.raises(
        HandshakeAuthenticationError
    ):

        respond_to_handshake(
            restored,

            context["bob"],

            context["bob_registry"],

            context["bob_private"],

            context["alice_public"],
        )

    assert context["bob"].state == (
        SessionState.PENDING
    )

    assert len(context["bob_registry"]) == 0

@pytest.mark.parametrize(
    "field",
    [
        "signature",
        "ephemeral_public_key",
        "init_hash",
    ],
)
def test_response_cryptographic_payload_tampering(
    context,
    field,
):

    alice = context["alice"]
    bob = context["bob"]

    initiation = transfer_payload(
        context["initiator"].start(),
        alice,
        bob,
    )

    response, _ = respond_to_handshake(
        initiation,

        bob,
        context["bob_registry"],

        context["bob_private"],
        context["alice_public"],
    )

    outgoing = build_key_exchange_send_frame(
        bob.identity,
        response,
    )

    incoming = simulate_backend_relay(
        outgoing,
        bob.identity,
    )

    payload = incoming["data"]["payload"]

    payload[field] = flip_encoded_byte(
        payload[field]
    )

    restored = parse_key_exchange_receive_frame(
        json.dumps(incoming),
        alice.identity,
    )

    with pytest.raises(
        HandshakeAuthenticationError
    ):

        context["initiator"].finish(
            restored
        )

    assert alice.state == SessionState.CLOSED

def test_reflected_confirmation_frame_rejected(
    context,
):

    alice_controller, _ = (
        establish_confirmation_controllers(
            context
        )
    )

    proof = alice_controller.start()

    outgoing = build_key_exchange_send_frame(
        context["alice"].identity,
        proof,
    )

    reflected = simulate_backend_relay(
        outgoing,
        context["alice"].identity,
    )

    # Forge the outer routing metadata.

    alice_identity = context["alice"].identity

    reflected["data"].update({
        "sender_id": alice_identity.peer_user_id,

        "sender_device_id": (
            alice_identity.peer_device_id
        ),

        "recipient_id": (
            alice_identity.local_user_id
        ),

        "recipient_device_id": (
            alice_identity.local_device_id
        ),
    })

    with pytest.raises(
        KeyExchangeFrameIdentityError
    ):

        parse_key_exchange_receive_frame(
            json.dumps(reflected),
            alice_identity,
        )

    assert context["alice"].state == (
        SessionState.CONFIRMING
    )

def test_reflected_proof_with_forged_role(
    context,
):

    alice_controller, _ = (
        establish_confirmation_controllers(
            context
        )
    )

    proof = alice_controller.start()

    identity = context["alice"].identity

    reflected = {
        "v": 1,
        "type": "key_exchange",

        "data": {
            "sender_id": identity.peer_user_id,

            "sender_device_id": (
                identity.peer_device_id
            ),

            "recipient_id": identity.local_user_id,

            "recipient_device_id": (
                identity.local_device_id
            ),

            "payload": {
                **proof.to_dict(),

                "role": "responder",
            },
        },
    }

    restored = parse_key_exchange_receive_frame(
        json.dumps(reflected),
        identity,
    )

    assert type(restored) is ConfirmationMessage

    with pytest.raises(
        ConfirmationAuthenticationError
    ):

        alice_controller.finish(restored)

    assert context["alice"].state == (
        SessionState.CLOSED
    )

def test_modified_confirmation_proof_rejected(
    context,
):

    alice_controller, bob_controller = (
        establish_confirmation_controllers(
            context
        )
    )

    proof = alice_controller.start()

    outgoing = build_key_exchange_send_frame(
        context["alice"].identity,
        proof,
    )

    incoming = simulate_backend_relay(
        outgoing,
        context["alice"].identity,
    )

    payload = incoming["data"]["payload"]

    payload["proof"] = flip_encoded_byte(
        payload["proof"]
    )

    restored = parse_key_exchange_receive_frame(
        json.dumps(incoming),
        context["bob"].identity,
    )

    with pytest.raises(
        ConfirmationAuthenticationError
    ):

        bob_controller.respond(restored)

    assert context["bob"].state == (
        SessionState.CLOSED
    )

@pytest.mark.parametrize(
    "payload_type",
    [
        "init",
        "response",
        "confirmation",
    ],
)
def test_ack_cannot_activate_confirming_session(
    context,
    payload_type,
):

    alice_controller, _ = (
        establish_confirmation_controllers(
            context
        )
    )

    alice_controller.start()

    alice = context["alice"]

    ack = {
        "v": 1,
        "type": "key_exchange_ack",

        "data": {
            "session_id": alice.session_id,

            "payload_type": payload_type,
        },
    }

    with pytest.raises(
        KeyExchangeFrameValidationError
    ):

        parse_key_exchange_receive_frame(
            json.dumps(ack),
            alice.identity,
        )

    assert alice.state == (
        SessionState.CONFIRMING
    )

    assert not alice_controller.finished

def test_replayed_init_frame_rejected(context):

    _, incoming = make_init_receive_frame(
        context
    )

    bob = context["bob"]

    restored = parse_key_exchange_receive_frame(
        json.dumps(incoming),
        bob.identity,
    )

    respond_to_handshake(
        restored,

        bob,
        context["bob_registry"],

        context["bob_private"],
        context["alice_public"],
    )

    duplicate_session = SecureSession(
        bob.identity
    )

    replayed = parse_key_exchange_receive_frame(
        json.dumps(incoming),
        duplicate_session.identity,
    )

    with pytest.raises(DuplicateSessionError):

        respond_to_handshake(
            replayed,

            duplicate_session,

            context["bob_registry"],

            context["bob_private"],
            context["alice_public"],
        )

def test_replayed_response_frame_rejected(
    context,
):

    alice = context["alice"]
    bob = context["bob"]

    initiator = context["initiator"]

    initiation = transfer_payload(
        initiator.start(),
        alice,
        bob,
    )

    response, _ = respond_to_handshake(
        initiation,

        bob,
        context["bob_registry"],

        context["bob_private"],
        context["alice_public"],
    )

    restored = transfer_payload(
        response,
        bob,
        alice,
    )

    initiator.finish(restored)

    with pytest.raises(HandshakeStateError):

        initiator.finish(restored)

def test_replayed_confirmation_frame_rejected(
    context,
):

    alice_controller, bob_controller = (
        establish_confirmation_controllers(
            context
        )
    )

    alice = context["alice"]
    bob = context["bob"]

    proof = transfer_payload(
        alice_controller.start(),
        alice,
        bob,
    )

    response = bob_controller.respond(proof)

    restored_response = transfer_payload(
        response,
        bob,
        alice,
    )

    alice_controller.finish(
        restored_response
    )

    with pytest.raises(
        ConfirmationStateError
    ):

        bob_controller.respond(proof)

    with pytest.raises(
        ConfirmationStateError
    ):

        alice_controller.finish(
            restored_response
        )

    assert alice.state == SessionState.ACTIVE

    assert bob.state == SessionState.ACTIVE

def test_handshake_frames_to_secure_messaging(
    context,
):

    alice_controller, bob_controller = (
        establish_confirmation_controllers(
            context
        )
    )

    alice = context["alice"]
    bob = context["bob"]

    init_proof = transfer_payload(
        alice_controller.start(),
        alice,
        bob,
    )

    response_proof = transfer_payload(
        bob_controller.respond(init_proof),
        bob,
        alice,
    )

    alice_controller.finish(response_proof)

    assert alice.state == SessionState.ACTIVE

    assert bob.state == SessionState.ACTIVE

    # Alice -> Bob

    first = encrypt_secure_message(
        session=alice,

        signing_private_key=(
            context["alice_private"]
        ),

        plaintext=b"Hello Bob",
    )

    recovered = decrypt_secure_message(
        session=bob,

        trusted_signing_public_key=(
            context["alice_public"]
        ),

        envelope=first,
    )

    assert recovered == b"Hello Bob"

    # Bob -> Alice

    second = encrypt_secure_message(
        session=bob,

        signing_private_key=(
            context["bob_private"]
        ),

        plaintext=b"Hello Alice",
    )

    recovered = decrypt_secure_message(
        session=alice,

        trusted_signing_public_key=(
            context["bob_public"]
        ),

        envelope=second,
    )

    assert recovered == b"Hello Alice"

    assert first.header.sequence == 1

    assert second.header.sequence == 1

    # Replay must remain rejected.

    with pytest.raises(ReplayRejectedError):

        decrypt_secure_message(
            session=bob,

            trusted_signing_public_key=(
                context["alice_public"]
            ),

            envelope=first,
        )

def test_handshake_to_secure_websocket_frame(
    context,
):

    alice_controller, bob_controller = (
        establish_confirmation_controllers(
            context
        )
    )

    alice = context["alice"]
    bob = context["bob"]

    proof = transfer_payload(
        alice_controller.start(),
        alice,
        bob,
    )

    response = transfer_payload(
        bob_controller.respond(proof),
        bob,
        alice,
    )

    alice_controller.finish(response)

    outgoing = build_secure_send_frame(
        session=alice,

        signing_private_key=(
            context["alice_private"]
        ),

        plaintext=b"Secure WebSocket message",
    )

    incoming = {
        "v": outgoing["v"],

        "type": "message",

        "data": {
            **outgoing["data"],

            "type": "message",

            "sender_id": (
                alice.identity.local_user_id
            ),

            "sender_device_id": (
                alice.identity.local_device_id
            ),

            "id": str(uuid.uuid4()),

            "created_at": (
                "2026-12-11T00:00:00Z"
            ),
        },
    }

    recovered = decrypt_secure_receive_frame(
        session=bob,

        trusted_signing_public_key=(
            context["alice_public"]
        ),

        raw_frame=json.dumps(incoming),
    )

    assert recovered == (
        b"Secure WebSocket message"
    )

    assert bob.highest_received_sequence == 1

    # Changing server metadata cannot
    # bypass replay protection.

    replayed = deepcopy(incoming)

    replayed["data"]["id"] = str(uuid.uuid4())

    with pytest.raises(ReplayRejectedError):

        decrypt_secure_receive_frame(
            session=bob,

            trusted_signing_public_key=(
                context["alice_public"]
            ),

            raw_frame=json.dumps(replayed),
        )

