"""Peer evidence originates at locally generated keys; REST only carries candidates."""

from uuid import uuid4

from client.application.directory import DeviceAvailability, DeviceCandidate
from client.crypto.fingerprint import generate_fingerprint
from client.crypto.key_manager import generate_ed25519_keypair, generate_x25519_keypair, serialize_public_key
from client.crypto.serialization import encode_base64
from client.device.trust import Fingerprints
from tests.client.device_key_fixtures import DeviceRest
from tests.client.test_messages import BOB
from tests.client.test_schema_v2 import DEVICE, PEER_DEVICE


def peer(user_id=BOB, device_id=PEER_DEVICE):
    x, e = generate_x25519_keypair()[1], generate_ed25519_keypair()[1]
    evidence = Fingerprints(generate_fingerprint(x), generate_fingerprint(e))
    return DeviceCandidate(device_id, user_id, "peer", encode_base64(serialize_public_key(x)),
                           encode_base64(serialize_public_key(e)), DeviceAvailability.ACTIVE), evidence


def payload(candidate):
    return {"id": candidate.device_id, "user_id": candidate.user_id, "name": candidate.name,
            "x25519_public_key": candidate.x25519_public_key, "ed25519_public_key": candidate.ed25519_public_key}


class TrustRest(DeviceRest):
    def __init__(self, local_device=DEVICE):
        super().__init__()
        self.local_device = local_device
        self.peer, self.evidence = peer()
        self.second, self.second_evidence = peer(device_id=str(uuid4()))

    async def respond(self, method, path, kwargs):
        if path == "/users/bob/devices":
            return [payload(item) for item in (self.peer, self.second)]
        if path == "/users/alice/devices":
            return [dict(item) for item in self.devices if item["status"] == "active"]
        result = await super().respond(method, path, kwargs)
        if path == "/devices" and method == "POST":
            result["id"] = self.local_device
        return result
