"""Local verifier tests only. No server or transport authentication is implied."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from uuid import uuid4

import pytest

from client.crypto.key_manager import generate_ed25519_keypair
from client.crypto.signature import sign_message
from client.device import _possession as possession
from client.device._possession import DeviceChallenge, InvalidChallenge, PendingDeviceProof
from client.domain.context import AccountScope
from client.protocol.constants import HANDSHAKE_INIT_DOMAIN, SIGNATURE_DOMAIN


@pytest.fixture
def pending(monkeypatch):
    monkeypatch.setattr(possession, "time", lambda: 1000)
    scope = AccountScope("https://chat.test", uuid4())
    device, connection = str(uuid4()), str(uuid4())
    private, public = generate_ed25519_keypair()
    pins = {(scope, scope.account_id, device): public}
    verifier = PendingDeviceProof(scope, device, connection, lambda *binding: pins.get(binding), server_id="srv")
    challenge = DeviceChallenge.parse(verifier.challenge_bytes, scope, device, connection, server_id="srv")
    return verifier, challenge, private, pins


def test_parallel_consumption(pending):
    verifier, challenge, private, _ = pending
    signature = sign_message(private, challenge.signing_input())

    def consume(_):
        return verifier.consume(signature, connection_id=challenge.connection_id)

    with ThreadPoolExecutor(max_workers=8) as pool:
        assert sum(pool.map(consume, range(32))) == 1
    assert not consume(None)


def test_replay_to_fresh_challenge(pending):
    verifier, challenge, private, pins = pending
    another = PendingDeviceProof(challenge.scope, challenge.device_id, challenge.connection_id,
                                 lambda *binding: pins.get(binding), server_id="srv")
    assert verifier.challenge_bytes != another.challenge_bytes
    signature = sign_message(private, challenge.signing_input())
    assert verifier.consume(signature, connection_id=challenge.connection_id)
    assert not another.consume(signature, connection_id=challenge.connection_id)


@pytest.mark.parametrize("change", ["nonce", "server", "account", "device", "connection", "challenge_id", "lifetime"])
def test_modified_signed_fields(pending, change):
    verifier, challenge, private, _ = pending
    modified = {
        "nonce": replace(challenge, nonce=b"X" * 32),
        "server": replace(challenge, server_id="foreign"),
        "challenge_id": replace(challenge, challenge_id=str(uuid4())),
        "account": replace(challenge, scope=replace(challenge.scope, account_id=uuid4())),
        "device": replace(challenge, device_id=str(uuid4())),
        "connection": replace(challenge, connection_id=str(uuid4())),
        "lifetime": replace(challenge, expires_at=1059),
    }[change]
    signature = sign_message(private, modified.signing_input())
    assert not verifier.consume(signature, connection_id=challenge.connection_id)


@pytest.mark.parametrize("prefix", [b"", HANDSHAKE_INIT_DOMAIN, SIGNATURE_DOMAIN])
def test_signature_from_other_domain_is_rejected_and_consumed(pending, prefix):
    verifier, challenge, private, _ = pending
    signature = sign_message(private, prefix + verifier.challenge_bytes)
    assert not verifier.consume(signature, connection_id=challenge.connection_id)
    correct = sign_message(private, challenge.signing_input())
    assert not verifier.consume(correct, connection_id=challenge.connection_id)


@pytest.mark.parametrize("failure", ["wrong_key", "truncated", "wrong_connection", "revoked",
                                      "replaced", "expired", "monotonic_expiry", "rollback"])
def test_verifier_fails_closed(pending, failure, monkeypatch):
    verifier, challenge, private, pins = pending
    connection = challenge.connection_id
    if failure == "wrong_key":
        private = generate_ed25519_keypair()[0]
    signature = sign_message(private, challenge.signing_input())
    if failure == "truncated":
        signature = signature[:-1]
    elif failure == "wrong_connection":
        connection = str(uuid4())
    elif failure == "revoked":
        pins.clear()
    elif failure == "replaced":
        pins[next(iter(pins))] = generate_ed25519_keypair()[1]
    elif failure == "expired":
        monkeypatch.setattr(possession, "time", lambda: 1060)
    elif failure == "monotonic_expiry":
        monkeypatch.setattr(possession, "monotonic", lambda: verifier._deadline)
    elif failure == "rollback":
        monkeypatch.setattr(possession, "time", lambda: 999)
    assert not verifier.consume(signature, connection_id=connection)
    if failure == "wrong_connection":
        assert verifier.consume(signature, connection_id=challenge.connection_id)


def test_unknown_device_cannot_receive_challenge(pending):
    _, challenge, _, _ = pending
    with pytest.raises(InvalidChallenge):
        PendingDeviceProof(challenge.scope, challenge.device_id, challenge.connection_id, lambda *_: None,
                           server_id="srv")


def test_resolver_failure_cannot_be_retried(pending):
    _, challenge, private, pins = pending
    available = True

    def resolve(*key):
        if not available:
            raise RuntimeError("resolver unavailable")
        return pins.get(key)

    verifier = PendingDeviceProof(challenge.scope, challenge.device_id, challenge.connection_id, resolve,
                                  server_id="srv")
    issued = DeviceChallenge.parse(verifier.challenge_bytes, challenge.scope, challenge.device_id,
                                   challenge.connection_id, server_id="srv")
    signature = sign_message(private, issued.signing_input())
    available = False
    assert not verifier.consume(signature, connection_id=challenge.connection_id)
    available = True
    assert not verifier.consume(signature, connection_id=challenge.connection_id)
