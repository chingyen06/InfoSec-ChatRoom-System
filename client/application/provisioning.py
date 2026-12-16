"""P2 handoff for an external secure identity provider, not a key store.

load_material exports public keys and opaque references for keys that ALREADY
exist. bind_device atomically records the backend-assigned ID in the provider's
own metadata. Neither method may generate replacement keys or export private keys.
The existing IdentityProvider.load_identity contract is retained.
"""

import base64
import binascii
from dataclasses import dataclass
from typing import Protocol

from client.application.context import ApplicationContractError
from client.application.identity import DeviceIdentity
from client.application.ports import IdentityProvider
from client.domain.context import AccountScope


@dataclass(frozen=True, slots=True, repr=False)
class DeviceKeyMaterial:
    scope: AccountScope
    name: str
    x25519_public_key: str
    ed25519_public_key: str
    x25519_key_ref: str
    ed25519_key_ref: str

    def __post_init__(self):
        if type(self.scope) is not AccountScope or type(self.name) is not str or not 1 <= len(self.name) <= 64:
            raise ApplicationContractError("Device material requires a scope and device name")
        for reference in (self.x25519_key_ref, self.ed25519_key_ref):
            if (type(reference) is not str or not reference.strip()
                    or any(ord(char) < 32 or ord(char) == 127 for char in reference)):
                raise ApplicationContractError("Key references must be opaque nonempty text without controls")
        for public in (self.x25519_public_key, self.ed25519_public_key):
            try:
                if type(public) is not str or len(public) != 44:
                    raise ValueError
                decoded = base64.b64decode(public, validate=True)
                if len(decoded) != 32 or base64.b64encode(decoded).decode("ascii") != public:
                    raise ValueError
            except (ValueError, binascii.Error):
                raise ApplicationContractError("Device public keys must be canonical 32-byte Base64") from None


class DeviceProvisioningProvider(IdentityProvider, Protocol):
    async def load_material(self, scope: AccountScope) -> DeviceKeyMaterial | None: ...

    async def bind_device(self, material: DeviceKeyMaterial, device_id: str) -> DeviceIdentity: ...
