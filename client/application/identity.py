"""Local identity references supplied by a device/key-management provider."""

from dataclasses import dataclass

from client.application.context import ApplicationContractError
from client.domain.context import AccountScope, normalize_uuid


@dataclass(frozen=True, slots=True, repr=False)
class DeviceIdentity:
    """Device metadata and opaque key references, without private key material.

    These references use the provider's format. Creating this value does not
    register a device, verify trust, or establish a cryptographic Session.
    """

    scope: AccountScope
    device_id: str
    x25519_key_ref: str
    ed25519_key_ref: str

    def __post_init__(self) -> None:
        if type(self.scope) is not AccountScope:
            raise ApplicationContractError("Identity requires an AccountScope")
        try:
            object.__setattr__(self, "device_id", normalize_uuid(self.device_id))
        except ValueError:
            raise ApplicationContractError("Device identifier must be a UUID") from None
        for reference in (self.x25519_key_ref, self.ed25519_key_ref):
            if (
                type(reference) is not str
                or not reference.strip()
                or any(ord(char) < 32 or ord(char) == 127 for char in reference)
            ):
                raise ApplicationContractError("Key references must be nonempty strings without controls")
