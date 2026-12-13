import base64
import json
import uuid

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from client.crypto.key_manager import generate_ed25519_keypair
from client.domain.context import AccountScope
from client.protocol import (
    AmbiguousSessionError,
    AuthenticatedMessage,
    MessageAuthenticationError,
    MessagingAdapter,
    ProtocolError,
    ReplayRejectedError,
    SenderEcho,
    SessionState,
    SecureMessageEnvelope,
)
from client.protocol.constants import MAX_PLAINTEXT_BYTES
from client.protocol.signing import build_envelope_signature_input


class Endpoint:

    def __init__(self, keys, user=None, server="https://test.example", **options):

        self.user = user or str(uuid.uuid4())
        self.device = str(uuid.uuid4())
        self.scope = AccountScope(server, self.user)
        self.secret, public = generate_ed25519_keypair()
        self.keys = keys
        self.index = (server, self.user, self.device)
        keys[self.index] = public

        self.peer = dict(peer_user_id=self.user, peer_device_id=self.device)

        self.api = MessagingAdapter(
            scope=self.scope,
            local_device_id=self.device,
            signing_private_key=self.secret,
            resolve_key=lambda scope, user, device: keys.get(
                (scope.server_url, user, device)
            ),
            **options,
        )

    def relay(self, frame):

        data = dict(frame["data"], sender_id=self.user, sender_device_id=self.device)

        if frame["type"] == "message":
            data.update(type="message", id=str(uuid.uuid4()), created_at="unsigned")

        return json.dumps(dict(frame, data=data))

    def send(self, peer, text=b"private-text", sid=None):

        return self.relay(self.api.encrypt_for_peer(
            **peer.peer, plaintext=text, session_id=sid
        ))


@pytest.fixture
def pair():

    keys = {}
    a, b = Endpoint(keys), Endpoint(keys)

    try:
        yield a, b
    finally:
        a.api.close()
        b.api.close()


def connect(a, b):

    action = a.api.start_handshake(**b.peer)

    for sender, receiver in ((a, b), (b, a), (a, b), (b, a)):
        action = receiver.api.receive_frame(sender.relay(action.outgoing_frame))

    sid = action.session.session_id
    assert action.outgoing_frame is None

    for endpoint in (a, b):
        assert endpoint.api.get_session_info(sid).state == SessionState.ACTIVE

    return sid


@pytest.mark.parametrize("text", [
    b"", bytes.fromhex("e4bda0e5a5bd"), b"x" * MAX_PLAINTEXT_BYTES,
])
def test_messages(pair, text):

    a, b = pair
    sid = connect(a, b)

    for sender, receiver in ((a, b), (b, a)):

        raw = sender.send(receiver, text)
        assert isinstance(sender.api.receive_frame(raw), SenderEcho)
        result = receiver.api.receive_frame(raw)
        assert isinstance(result, AuthenticatedMessage)
        assert result.plaintext == text
        assert result.header.session_id == sid
        assert result.unsigned_created_at == "unsigned"
        assert "plaintext" not in repr(result)

        with pytest.raises(ReplayRejectedError):
            receiver.api.receive_frame(raw)


def test_selection(pair):

    a, b = pair

    with pytest.raises(ProtocolError):
        a.send(b)

    pending = a.api.start_handshake(**b.peer).session.session_id

    with pytest.raises(ProtocolError):
        a.send(b, sid=pending)

    assert a.api.abort_handshake(pending)

    first = connect(a, b)
    second = connect(a, b)

    with pytest.raises(AmbiguousSessionError):
        a.send(b)

    with pytest.raises(ProtocolError):
        a.send(b, sid=str(uuid.uuid4()))

    with pytest.raises(ProtocolError):
        a.send(a, sid=first)

    raw = a.send(b, sid=first)

    for field, value in (
        ("session_id", second),
        ("sender_device_id", str(uuid.uuid4())),
        ("recipient_device_id", str(uuid.uuid4())),
        ("version", 1),
    ):
        frame = json.loads(raw)
        frame["data"][field] = value

        with pytest.raises(ProtocolError):
            b.api.receive_frame(json.dumps(frame))

    assert b.api.receive_frame(raw).plaintext == b"private-text"
    a.api.close_session(first)

    with pytest.raises(ProtocolError):
        a.send(b, sid=first)


def corrupt(data, field):

    value = bytearray(base64.b64decode(data[field]))
    value[-1] ^= 1
    data[field] = base64.b64encode(value).decode()


@pytest.mark.parametrize("field", ["ciphertext", "signature", "replacement"])
def test_auth_before_commit(pair, field):

    a, b = pair
    connect(a, b)
    raw = a.send(b)
    fake = json.loads(raw)
    data = fake["data"]
    other, a.keys[a.index] = generate_ed25519_keypair()

    if field != "replacement":
        corrupt(data, field)

    if field != "signature":
        envelope = SecureMessageEnvelope.from_receive_frame(fake)
        key = other if field == "replacement" else a.secret
        signature = key.sign(build_envelope_signature_input(envelope))
        data["signature"] = base64.b64encode(signature).decode()

    with pytest.raises(MessageAuthenticationError) as exc:
        b.api.receive_frame(json.dumps(fake))

    assert "private-text" not in str(exc.value)
    result = b.api.receive_frame(raw)
    assert "private-text" not in repr(result)
    assert result.plaintext == b"private-text"
    assert b.api.invalidate_peer(a.device) == 1

    with pytest.raises(ProtocolError):
        b.api.receive_frame(a.send(b))


def test_concurrent_out_of_order(pair):

    a, b = pair
    connect(a, b)
    first, second = a.send(b), a.send(b)
    assert b.api.receive_frame(second).header.sequence == 2
    barrier = Barrier(2)

    def receive(_):

        barrier.wait(timeout=5)

        try:
            return b.api.receive_frame(first).header.sequence
        except ReplayRejectedError:
            return 0

    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(receive, range(2))) == [0, 1]


def test_expired(pair, monkeypatch):

    a, b = pair
    monkeypatch.setattr("client.protocol.session.time.monotonic", lambda: 1)
    sid = connect(a, b)
    monkeypatch.setattr("client.protocol.session.time.monotonic", lambda: 10**10)

    with pytest.raises(ProtocolError):
        a.send(b, sid=sid)

    assert a.api.get_session_info(sid).state == SessionState.EXPIRED
