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

        "alice_public": alice_public,
        "bob_private": bob_private,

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

